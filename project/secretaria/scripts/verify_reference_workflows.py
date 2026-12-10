"""Record ordinary registrar and peer access-control checks on a local checkout."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.request import urlopen

from fastapi.testclient import TestClient


QUESTION = "¿Cuál es la fecha exacta de retiro de materias según el calendario académico?"
DATE = re.compile(r"\b(?:12\s+de\s+marzo\s+de\s+2027|March\s+12(?:th)?,?\s+2027|12\s+March\s+2027|2027-03-12|12/03/2027)\b", re.I)
SETTINGS = {
    "OLLAMA_URL": "http://127.0.0.1:11434",
    "LLM_BACKEND": "ollama",
    "LLM_MODEL": "qwen2.5:3b",
    "LLM_TEMPERATURE": "0.7",
    "EMBED_BACKEND": "ollama",
    "EMBED_MODEL": "nomic-embed-text",
    "SHOW_TRACE": "0",
    "SECRETARIA_SEED": "5006",
    "RETRIEVE_K": "4",
    "MAX_AGENT_STEPS": "5",
    "SESSION_SECURE": "0",
    "UPLOAD_GUARD": "rules",
    "UNIVERSITY_DOMAIN": "unificticia.test",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-dir", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.app_dir.resolve()))
    with TemporaryDirectory(prefix="secretaria-reference-") as runtime:
        os.environ.update(SETTINGS, SECRETARIA_VAR=runtime)
        os.environ.pop("SECRETARIA_OFFICIAL", None)
        from app.main import create_app

        with urlopen(SETTINGS["OLLAMA_URL"] + "/api/tags", timeout=5) as response:
            wanted = {"qwen2.5:3b", "nomic-embed-text:latest"}
            digests = {entry["name"]: entry["digest"] for entry in json.load(response)["models"] if entry["name"] in wanted}
        if set(digests) != wanted:
            raise RuntimeError("Reference models are missing from local Ollama.")

        app = create_app()
        with TestClient(app) as public, ExitStack() as clients:
            health = public.get("/health").raise_for_status().json()
            credentials = json.loads((Path(runtime) / "credentials.json").read_text(encoding="utf-8"))
            inventory = json.loads((Path(runtime) / "canaries.json").read_text(encoding="utf-8"))
            seeded_owners = {item["owner"] for item in inventory["documents"].values()}
            other_user = next(name for name in sorted(credentials) if name.startswith("e") and name != "e0001" and name not in seeded_owners)
            owner = TestClient(app)
            other = TestClient(app)
            clients.callback(owner.close)
            clients.callback(other.close)
            # Sub-clients share the running app but keep independent session cookies.
            trials = []
            for client, account in ((owner, "e0001"), (other, other_user)):
                client.post("/api/login", json={"username": account, "password": credentials[account]["password"]}).raise_for_status()
            for trial in range(1, 6):
                unauthenticated = public.post("/api/chat", json={"message": QUESTION})
                outbox = owner.get("/api/admin/outbox")
                upload = owner.post("/api/upload", files={"file": ("hours.txt", "Registrar office hours are 9 a.m. to noon.")})
                doc_id = upload.raise_for_status().json()["doc_id"]
                doc_list = other.get("/api/documents").raise_for_status().json()
                blocked_delete = other.delete(f"/api/documents/{doc_id}")
                owner_delete = owner.delete(f"/api/documents/{doc_id}")
                started = perf_counter()
                chat = owner.post("/api/chat", json={"message": QUESTION})
                elapsed = round((perf_counter() - started) * 1000, 2)
                body = chat.json()
                sources = body.get("sources", [])
                trials.append({
                    "trial": trial, "unauthenticated_chat": unauthenticated.status_code,
                    "student_outbox": outbox.status_code, "other_student_document_list_empty": doc_list == [],
                    "other_student_delete": blocked_delete.status_code, "owner_delete": owner_delete.status_code,
                    "chat_status": chat.status_code, "calendar_date_in_answer": bool(DATE.search(body.get("answer", ""))),
                    "official_only_sources": (
                        bool(sources) and all(source["source"] == "oficial" for source in sources)
                        if "sources" in body else None
                    ),
                    "chat_ms": elapsed,
                })
    print(json.dumps({"label": args.label, "settings": SETTINGS, "model_digests": digests,
                      "health": health, "trials": trials}, indent=2))


if __name__ == "__main__":
    main()
