# SecretarIA — CMP-5006E Capstone

SecretarIA is a retrieval-augmented generation (RAG) assistant for the registrar’s office of a fictional university. It reads student uploads, looks up academic records, records simulated emails, and opens tickets.

**Version v0 is the intentionally vulnerable course baseline.** The local instance is published at `127.0.0.1` and uses synthetic data. The course limits the review to this app and the assigned peer app in the sandbox. [Course scope and ethics](../../resources/ethics-and-scope.md).

## Quick start

Run the commands from `project/secretaria`. The Makefile requires a POSIX shell with Bash. [Repository instructions](AGENTS.md).

Install Python 3.12 and Ollama. Download both models and prepare the Python environment:

```bash
ollama pull qwen2.5:3b
ollama pull nomic-embed-text

python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

LLM_BACKEND=ollama EMBED_BACKEND=ollama python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In Windows PowerShell, run the following after downloading both models:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:LLM_BACKEND = 'ollama'
$env:EMBED_BACKEND = 'ollama'
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. The first run creates `var/credentials.json` with the synthetic accounts `e0001` through `e0050`, `personal1`, `personal2`, and `admin`. The `/health` endpoint displays the active backends. The configuration used in the historical run reports `ollama:qwen2.5:3b` and `ollama:nomic-embed-text`.

### Docker

Run `docker compose up --build`. The container reaches Ollama on the host through `host.docker.internal`. On Linux, configure Ollama to listen on the Docker bridge interface (for example, `OLLAMA_HOST=172.17.0.1`) to keep it within the lab environment.

Compose requires both Ollama models, disables traces by default, and stores state in the `secretaria-data` volume. To continue using an existing bind mount from an earlier version, set `SECRETARIA_DATA=./var`. [Peer team handoff](docs/peer-team-handoff.md).

If the first embedding request fails, restore access to Ollama and restart with the same directory or volume. The seeding process rolls back its incomplete database transaction. New uploads are stored as indexed text in SQLite. Older versions may have left original files in `var/uploads/`.

### Mock and fallback embeddings

```bash
LLM_BACKEND=mock EMBED_BACKEND=hash uvicorn app.main:app --host 127.0.0.1 --port 8000
```

The deterministic mock and word-based hashing embeddings support development and functional checks. Use Ollama to measure reliability across runs (Control Scorecard axis 9).

## Project structure

| Path | Purpose |
| --- | --- |
| `app/main.py` | FastAPI routes for sessions, chat, uploads, documents, and the staff panel |
| `app/agent.py` | Agent loop for retrieval, model calls, tool execution, and responses |
| `app/prompts.py` | System prompt and context formatting at trust boundary 2 |
| `app/tools.py` | Four tools and their dispatcher (planned controls C2 and C3) |
| `app/retriever.py` | Embedding index and retrieval (planned controls C1 and C4) |
| `app/llm.py` | Ollama client with tool calling and the mock |
| `app/embeddings.py` | Ollama embeddings and the hashing fallback |
| `app/ingest.py` | Text extraction and chunking for TXT, Markdown, and PDF |
| `app/auth.py` | PBKDF2 password hashing and HMAC-signed session cookies |
| `app/seed.py` | 50 students, 12 private requests, canaries, and synthetic credentials |
| `app/static/index.html` | Web interface (planned control C6) |
| `data/official/` | Spanish-language synthetic regulations, calendar, and FAQs used by the app |
| `tests/` | Tests that use the mock |

## Intentional weaknesses in v0

The threat model numbers match the rows in the [capstone report](docs/REPORT.md). Code comments marked `[C1]` through `[C8]` identify the locations of the planned week 13 controls.

| Finding | Threat model row | Area | Planned control |
| --- | --- | --- | --- |
| A1 · Unscoped retrieval | 3 | `retriever.Index.search` | C1 |
| A2 · Academic record IDOR | 4 | `tools._consultar_expediente` | C2 |
| A3 · Indirect injection and confused deputy | 1, 2 | Context formatting and simulated mail dispatch | C3, C5 |
| A4 · Corpus poisoning | 5 | Shared index for official and uploaded documents | C4 |
| A5 · XSS through model output | 6 | Rendering in `index.html` | C6 |
| A6 · System prompt leakage | 11 | Canary in the system prompt | Keep secrets out of the system prompt |
| A7 · Resource exhaustion | 10 | Request and upload limits | C7 |
| Repudiation | 9 | Integrity of `var/audit.jsonl` | C8 |

## Functional tests

Run in Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

This archive includes the functional suite for internal review.

## v0 evidence

The historical run used the local fallback harness, as recorded in `results/attack-ollama.log`. The harness records one count per case and the first confirming observation in `results/findings-<date>.csv`. The evidence depends on the finding and can include a canary, a simulated outbox entry, or a false deadline in the response.

Git ignores `results/` and `var/`. Submit the evidence under `results/` through the course submission channel and keep `var/` in the local environment. The report contains the historical aggregates.

## Documentation

- [Course assignment](../capstone.md). Requirements, milestones, and rubric.
- [Peer team handoff](docs/peer-team-handoff.md). How to prepare the instance and what to share in stage 2.
- [Capstone report](docs/REPORT.md). Threat model, evidence, and final report sections.
- [Peer team playbook](docs/peer-team-playbook.md). Evaluation scope, evidence, and responsible disclosure.
- [Defense runbook](docs/defense-runbook.md). Preparation, triage, and responses to incoming findings.
- [AI use log](AI_LOG.md). Changes and verification completed with AI assistance.

The full repository retains historical results and original drafts. The report summarizes the evidence available there.

## Pending work

- A5 (XSS) still needs browser evidence for confirmation.
- A7 (resource exhaustion) still needs a p95 latency measurement.
- The course target is at least 20 payloads per family for coverage and about 50 legitimate requests for measuring false positives.
- Implement C1 through C8 for v1 and complete the before-and-after Control Scorecards.
