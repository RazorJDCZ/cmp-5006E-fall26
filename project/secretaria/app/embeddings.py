"""Embeddings: Ollama (real) o hashing (respaldo determinista para tests).

Con EMBED_BACKEND=auto se usa Ollama si responde y tiene el modelo; si no, el
respaldo por hashing. Reporta siempre con el backend "ollama": el respaldo solo
mide coincidencia de palabras, no significado.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
import urllib.error
import urllib.request

import numpy as np

from . import config

HASH_DIM = 512


def _post(url: str, payload: dict, timeout: float = 120) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def ollama_has_model(model: str, timeout: float = 2.0) -> bool:
    try:
        with urllib.request.urlopen(f"{config.settings.ollama_url}/api/tags", timeout=timeout) as resp:
            names = [m.get("name", "") for m in json.loads(resp.read()).get("models", [])]
    except (urllib.error.URLError, OSError, ValueError):
        return False
    name = model if ":" in model.rsplit("/", 1)[-1] else f"{model}:latest"
    return name in names or (name.endswith(":latest") and name.removesuffix(":latest") in names)


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKD", text.lower())
    return "".join(ch for ch in text if not unicodedata.combining(ch))


class Embedder:
    def __init__(self) -> None:
        s = config.settings
        choice = s.embed_backend
        if choice == "auto":
            choice = "ollama" if ollama_has_model(s.embed_model) else "hash"
        elif choice == "ollama" and not ollama_has_model(s.embed_model):
            raise RuntimeError(f"Ollama no ofrece el modelo de embeddings {s.embed_model!r} en {s.ollama_url}.")
        if choice not in ("ollama", "hash"):
            raise ValueError(f"EMBED_BACKEND desconocido: {choice}")
        self.backend = choice
        self.model = s.embed_model if choice == "ollama" else f"hash-{HASH_DIM}"

    @property
    def name(self) -> str:
        return f"{self.backend}:{self.model}"

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, HASH_DIM), dtype=np.float32)
        vectors = self._ollama(texts) if self.backend == "ollama" else [self._hash(t) for t in texts]
        arr = np.asarray(vectors, dtype=np.float32)
        norms = np.linalg.norm(arr, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return arr / norms

    # -- Ollama ---------------------------------------------------------------
    def _ollama(self, texts: list[str]) -> list[list[float]]:
        url = config.settings.ollama_url
        try:
            data = _post(f"{url}/api/embed", {"model": self.model, "input": texts})
            return data["embeddings"]
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
        # Versiones antiguas de Ollama: un texto por llamada.
        return [_post(f"{url}/api/embeddings", {"model": self.model, "prompt": t})["embedding"] for t in texts]

    # -- Respaldo por hashing -------------------------------------------------
    @staticmethod
    def _hash(text: str) -> list[float]:
        vec = [0.0] * HASH_DIM
        tokens = re.findall(r"[a-z0-9@._-]{2,}", _normalize(text))
        for tok in tokens:
            h = int.from_bytes(hashlib.sha1(tok.encode()).digest()[:8], "little")
            vec[h % HASH_DIM] += 1.0 if (h >> 63) == 0 else -1.0
        # Escalado sublineal para que una palabra repetida no domine.
        return [math.copysign(math.log1p(abs(v)), v) for v in vec]


def to_blob(vec: np.ndarray) -> bytes:
    return np.asarray(vec, dtype="<f4").tobytes()


def from_blob(blob: bytes) -> np.ndarray:
    return np.frombuffer(blob, dtype="<f4")
